use std::path::Path;
use std::sync::Mutex;

use proof_core::{AnchorReceipt, ProofError, ProofReceipt};
use proof_nda::NdaReceipt;
use rusqlite::{params, Connection, OptionalExtension};

/// Initial additive SQL migration creating all multi-tenant tables.
pub const MIGRATION_0001_UP: &str = include_str!("../migrations/0001_init.sql");

/// Matching rollback migration dropping all tables created by [`MIGRATION_0001_UP`].
pub const MIGRATION_0001_DOWN: &str = include_str!("../migrations/0001_init_down.sql");

/// Additive SQL migration adding `prev_batch_root` tamper-evident batch chain column.
pub const MIGRATION_0002_UP: &str = include_str!("../migrations/0002_batch_chain.sql");

/// Matching rollback migration dropping `prev_batch_root`.
pub const MIGRATION_0002_DOWN: &str = include_str!("../migrations/0002_batch_chain_down.sql");

/// Stored white-label tenant record (internal; NEVER serialized directly in HTTP DTOs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantRecord {
    /// Unique opaque tenant identifier.
    pub tenant_id: String,
    /// White-label brand display name.
    pub brand_name: String,
    /// Lowercase hex SHA-256 hash of the tenant's bearer API key.
    pub api_key_hash: String,
    /// Anchoring policy (`"ots_only"`, `"rfc3161_only"`, `"dual_triad"`).
    pub anchor_policy: String,
    /// Optional webhook callback URL.
    pub webhook_url: Option<String>,
    /// Optional webhook HMAC-SHA256 secret (internal only).
    pub webhook_secret: Option<String>,
    /// Maximum authenticated requests per 60-second window.
    pub rate_limit_per_min: u32,
    /// Creation timestamp in Unix seconds.
    pub created_at_unix: u64,
}

/// Stored stamp row scoped to a single tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredStamp {
    /// Opaque receipt identifier.
    pub receipt_id: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Self-contained LTV receipt.
    pub receipt: ProofReceipt,
    /// Merkle batch root once anchored, or `None` while pending.
    pub batch_root: Option<String>,
}

/// Stored hourly Merkle batch record scoped to a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBatch {
    /// Lowercase hex 32-byte RFC 6962 Merkle root.
    pub merkle_root: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Number of leaves in this batch.
    pub leaf_count: usize,
    /// Optional public anchor receipt (e.g. `OpenTimestamps`).
    pub anchor: Option<AnchorReceipt>,
    /// Batch creation timestamp in Unix seconds.
    pub created_at_unix: u64,
    /// Previous batch's `merkle_root` for this tenant (`None` for genesis batch).
    pub prev_batch_root: Option<String>,
}

/// Pluggable multi-tenant storage trait (`SqliteStore` in Phase 1; Postgres/RLS in Phase 2).
pub trait ProofStore: Send + Sync {
    /// Registers a new white-label tenant.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on constraint or storage failure.
    fn create_tenant(&self, tenant: &TenantRecord) -> Result<(), ProofError>;

    /// Looks up a tenant by its SHA-256 API key hash.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage error.
    fn find_tenant_by_key_hash(
        &self,
        api_key_hash: &str,
    ) -> Result<Option<TenantRecord>, ProofError>;

    /// Lists all tenants (used internally by the background Merkle batcher).
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage error.
    fn list_tenants(&self) -> Result<Vec<TenantRecord>, ProofError>;

    /// Persists a newly issued stamp for `tenant_id`.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage failure.
    fn insert_stamp(&self, tenant_id: &str, receipt: &ProofReceipt) -> Result<(), ProofError>;

    /// Group-commits multiple `(tenant_id, ProofReceipt)` stamps inside a single
    /// `BEGIN IMMEDIATE ... COMMIT` transaction, returning one independent `Result`
    /// per item so a single duplicate never aborts concurrent valid tenants.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if the transaction itself fails to begin or commit.
    fn insert_stamps_batch(
        &self,
        items: &[(String, ProofReceipt)],
    ) -> Result<Vec<Result<(), ProofError>>, ProofError>;

    /// Fetches a stamp strictly scoped to `tenant_id`.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage failure.
    fn get_stamp(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<StoredStamp>, ProofError>;

    /// Lists unbatched stamps for `tenant_id` in deterministic `created_at_unix, receipt_id` order.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage failure.
    fn list_unbatched_stamps(&self, tenant_id: &str) -> Result<Vec<StoredStamp>, ProofError>;

    /// Atomically persists a Merkle batch and updates all included stamps with their
    /// updated `ProofReceipt` JSON and `batch_root`.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on transaction failure.
    fn commit_batch(
        &self,
        batch: &StoredBatch,
        updated_receipts: &[ProofReceipt],
    ) -> Result<(), ProofError>;

    /// Fetches a Merkle batch strictly scoped to `tenant_id`.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage failure.
    fn get_batch(
        &self,
        tenant_id: &str,
        merkle_root: &str,
    ) -> Result<Option<StoredBatch>, ProofError>;

    /// Returns the most recent batch's `merkle_root` for `tenant_id`, or `None` if no batches exist.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage failure.
    fn get_latest_batch_root(&self, tenant_id: &str) -> Result<Option<String>, ProofError>;

    /// Verifies the unbroken append-only `prev_batch_root` chain for `tenant_id`,
    /// returning the total verified batch count.
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidMerkleProof`] if any link in the batch chain is broken.
    fn verify_tenant_batch_chain(&self, tenant_id: &str) -> Result<usize, ProofError>;

    /// Persists a signed Click-Wrap NDA receipt for `tenant_id`.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage failure.
    fn insert_nda(&self, tenant_id: &str, receipt: &NdaReceipt) -> Result<(), ProofError>;

    /// Atomically records `(tenant_id, event_id)` if unseen.
    /// Returns `Ok(true)` if newly inserted, or `Ok(false)` if it is a replay.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on storage failure.
    fn record_webhook_event_if_new(
        &self,
        tenant_id: &str,
        event_id: &str,
        seen_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<bool, ProofError>;
}

/// Ultra-lean `SQLite` WAL implementation of [`ProofStore`].
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

impl SqliteStore {
    /// Opens (or creates) a `SQLite` database at `path`, enables WAL mode and foreign keys,
    /// and applies [`MIGRATION_0001_UP`].
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if opening or migrating fails.
    pub fn open(path: &Path) -> Result<Self, ProofError> {
        let conn = Connection::open(path).map_err(|e| map_sql_err(&e))?;
        Self::init_conn(conn)
    }

    /// Opens an in-memory `SQLite` database and applies [`MIGRATION_0001_UP`].
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if initialization fails.
    pub fn open_in_memory() -> Result<Self, ProofError> {
        let conn = Connection::open_in_memory().map_err(|e| map_sql_err(&e))?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self, ProofError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -16000;
             PRAGMA mmap_size = 67108864;",
        )
        .map_err(|e| map_sql_err(&e))?;
        conn.execute_batch(MIGRATION_0001_UP)
            .map_err(|e| map_sql_err(&e))?;

        let has_prev_col: bool = conn
            .prepare("PRAGMA table_info(batches)")
            .map_err(|e| map_sql_err(&e))?
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| map_sql_err(&e))?
            .filter_map(Result::ok)
            .any(|name| name == "prev_batch_root");
        if !has_prev_col {
            conn.execute_batch(MIGRATION_0002_UP)
                .map_err(|e| map_sql_err(&e))?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Applies [`MIGRATION_0002_DOWN`] (used in migration reversibility tests).
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if rollback SQL fails.
    pub fn rollback_0002(&self) -> Result<(), ProofError> {
        let conn = self.lock_conn()?;
        conn.execute_batch(MIGRATION_0002_DOWN)
            .map_err(|e| map_sql_err(&e))
    }

    /// Applies [`MIGRATION_0001_DOWN`] (used in migration reversibility tests).
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if rollback SQL fails.
    pub fn rollback_0001(&self) -> Result<(), ProofError> {
        let conn = self.lock_conn()?;
        conn.execute_batch(MIGRATION_0001_DOWN)
            .map_err(|e| map_sql_err(&e))
    }

    /// Counts user tables currently present in `sqlite_master` (helper for tests).
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] on query failure.
    pub fn table_count(&self) -> Result<usize, ProofError> {
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_sql_err(&e))?;
        usize::try_from(count).map_err(|e| ProofError::Provider(e.to_string()))
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ProofError> {
        self.conn
            .lock()
            .map_err(|_| ProofError::Provider("sqlite mutex poisoned".to_owned()))
    }
}

impl ProofStore for SqliteStore {
    fn create_tenant(&self, tenant: &TenantRecord) -> Result<(), ProofError> {
        let conn = self.lock_conn()?;
        let created = i64::try_from(tenant.created_at_unix)
            .map_err(|_| ProofError::Provider("timestamp overflow".to_owned()))?;
        conn.execute(
            "INSERT INTO tenants (tenant_id, brand_name, api_key_hash, anchor_policy, webhook_url, webhook_secret, rate_limit_per_min, created_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                tenant.tenant_id,
                tenant.brand_name,
                tenant.api_key_hash,
                tenant.anchor_policy,
                tenant.webhook_url,
                tenant.webhook_secret,
                i64::from(tenant.rate_limit_per_min),
                created,
            ],
        )
        .map_err(|e| map_sql_err(&e))?;
        Ok(())
    }

    fn find_tenant_by_key_hash(
        &self,
        api_key_hash: &str,
    ) -> Result<Option<TenantRecord>, ProofError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT tenant_id, brand_name, api_key_hash, anchor_policy, webhook_url, webhook_secret, rate_limit_per_min, created_at_unix
                 FROM tenants WHERE api_key_hash = ?1",
            )
            .map_err(|e| map_sql_err(&e))?;
        stmt.query_row(params![api_key_hash], row_to_tenant)
            .optional()
            .map_err(|e| map_sql_err(&e))
    }

    fn list_tenants(&self) -> Result<Vec<TenantRecord>, ProofError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT tenant_id, brand_name, api_key_hash, anchor_policy, webhook_url, webhook_secret, rate_limit_per_min, created_at_unix
                 FROM tenants ORDER BY tenant_id ASC",
            )
            .map_err(|e| map_sql_err(&e))?;
        let rows = stmt
            .query_map([], row_to_tenant)
            .map_err(|e| map_sql_err(&e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| map_sql_err(&e))?);
        }
        Ok(out)
    }

    fn insert_stamp(&self, tenant_id: &str, receipt: &ProofReceipt) -> Result<(), ProofError> {
        let conn = self.lock_conn()?;
        let json = receipt.to_canonical_json()?;
        let created = i64::try_from(receipt.created_at_unix)
            .map_err(|_| ProofError::Provider("timestamp overflow".to_owned()))?;
        let mut stmt = conn
            .prepare_cached(
                "INSERT INTO stamps (receipt_id, tenant_id, sha256_hex, blake3_hex, receipt_json, batch_root, created_at_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
            )
            .map_err(|e| map_sql_err(&e))?;
        stmt.execute(params![
            receipt.receipt_id,
            tenant_id,
            receipt.digest.sha256,
            receipt.digest.blake3,
            json,
            created,
        ])
        .map_err(|e| map_sql_err(&e))?;
        Ok(())
    }

    fn insert_stamps_batch(
        &self,
        items: &[(String, ProofReceipt)],
    ) -> Result<Vec<Result<(), ProofError>>, ProofError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| map_sql_err(&e))?;

        let mut outcomes = Vec::with_capacity(items.len());
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO stamps (receipt_id, tenant_id, sha256_hex, blake3_hex, receipt_json, batch_root, created_at_unix)
                     VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
                )
                .map_err(|e| map_sql_err(&e))?;

            for (tenant_id, receipt) in items {
                let outcome = match (
                    receipt.to_canonical_json(),
                    i64::try_from(receipt.created_at_unix),
                ) {
                    (Ok(json), Ok(created)) => stmt
                        .execute(params![
                            receipt.receipt_id,
                            tenant_id,
                            receipt.digest.sha256,
                            receipt.digest.blake3,
                            json,
                            created,
                        ])
                        .map(|_| ())
                        .map_err(|e| map_sql_err(&e)),
                    (Err(e), _) => Err(e),
                    (_, Err(_)) => Err(ProofError::Provider("timestamp overflow".to_owned())),
                };
                outcomes.push(outcome);
            }
        }

        tx.commit().map_err(|e| map_sql_err(&e))?;
        Ok(outcomes)
    }

    fn get_stamp(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<StoredStamp>, ProofError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT receipt_id, tenant_id, receipt_json, batch_root
                 FROM stamps WHERE tenant_id = ?1 AND receipt_id = ?2",
            )
            .map_err(|e| map_sql_err(&e))?;
        let raw: Option<(String, String, String, Option<String>)> = stmt
            .query_row(params![tenant_id, receipt_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()
            .map_err(|e| map_sql_err(&e))?;

        match raw {
            None => Ok(None),
            Some((rid, tid, json, batch_root)) => Ok(Some(StoredStamp {
                receipt_id: rid,
                tenant_id: tid,
                receipt: ProofReceipt::from_json(&json)?,
                batch_root,
            })),
        }
    }

    fn list_unbatched_stamps(&self, tenant_id: &str) -> Result<Vec<StoredStamp>, ProofError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT receipt_id, tenant_id, receipt_json, batch_root
                 FROM stamps
                 WHERE tenant_id = ?1 AND batch_root IS NULL
                 ORDER BY created_at_unix ASC, receipt_id ASC",
            )
            .map_err(|e| map_sql_err(&e))?;
        let rows = stmt
            .query_map(params![tenant_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(|e| map_sql_err(&e))?;

        let mut out = Vec::new();
        for row in rows {
            let (rid, tid, json, batch_root) = row.map_err(|e| map_sql_err(&e))?;
            out.push(StoredStamp {
                receipt_id: rid,
                tenant_id: tid,
                receipt: ProofReceipt::from_json(&json)?,
                batch_root,
            });
        }
        Ok(out)
    }

    fn commit_batch(
        &self,
        batch: &StoredBatch,
        updated_receipts: &[ProofReceipt],
    ) -> Result<(), ProofError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(|e| map_sql_err(&e))?;

        let anchor_json = batch
            .anchor
            .as_ref()
            .map(|a| serde_json::to_string(a).map_err(|e| ProofError::Serialization(e.to_string())))
            .transpose()?;
        let leaf_count = i64::try_from(batch.leaf_count)
            .map_err(|_| ProofError::Provider("leaf_count overflow".to_owned()))?;
        let created = i64::try_from(batch.created_at_unix)
            .map_err(|_| ProofError::Provider("timestamp overflow".to_owned()))?;

        tx.execute(
            "INSERT INTO batches (merkle_root, tenant_id, leaf_count, anchor_json, created_at_unix, prev_batch_root)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                batch.merkle_root,
                batch.tenant_id,
                leaf_count,
                anchor_json,
                created,
                batch.prev_batch_root,
            ],
        )
        .map_err(|e| map_sql_err(&e))?;

        for receipt in updated_receipts {
            let json = receipt.to_canonical_json()?;
            tx.execute(
                "UPDATE stamps SET receipt_json = ?1, batch_root = ?2
                 WHERE tenant_id = ?3 AND receipt_id = ?4",
                params![json, batch.merkle_root, batch.tenant_id, receipt.receipt_id],
            )
            .map_err(|e| map_sql_err(&e))?;
        }

        tx.commit().map_err(|e| map_sql_err(&e))?;
        Ok(())
    }

    fn get_batch(
        &self,
        tenant_id: &str,
        merkle_root: &str,
    ) -> Result<Option<StoredBatch>, ProofError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT merkle_root, tenant_id, leaf_count, anchor_json, created_at_unix, prev_batch_root
                 FROM batches WHERE tenant_id = ?1 AND merkle_root = ?2",
            )
            .map_err(|e| map_sql_err(&e))?;
        let raw: Option<RawBatchRow> = stmt
            .query_row(params![tenant_id, merkle_root], |r| {
                Ok(RawBatchRow {
                    root: r.get(0)?,
                    tid: r.get(1)?,
                    count: r.get(2)?,
                    anchor_json: r.get(3)?,
                    created: r.get(4)?,
                    prev_batch_root: r.get(5)?,
                })
            })
            .optional()
            .map_err(|e| map_sql_err(&e))?;

        match raw {
            None => Ok(None),
            Some(row) => {
                let anchor = row
                    .anchor_json
                    .map(|j| {
                        serde_json::from_str::<AnchorReceipt>(&j)
                            .map_err(|e| ProofError::Serialization(e.to_string()))
                    })
                    .transpose()?;
                Ok(Some(StoredBatch {
                    merkle_root: row.root,
                    tenant_id: row.tid,
                    leaf_count: usize::try_from(row.count).unwrap_or(0),
                    anchor,
                    created_at_unix: u64::try_from(row.created).unwrap_or(0),
                    prev_batch_root: row.prev_batch_root,
                }))
            }
        }
    }

    fn get_latest_batch_root(&self, tenant_id: &str) -> Result<Option<String>, ProofError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT merkle_root FROM batches
                 WHERE tenant_id = ?1
                 ORDER BY created_at_unix DESC, rowid DESC
                 LIMIT 1",
            )
            .map_err(|e| map_sql_err(&e))?;
        stmt.query_row(params![tenant_id], |r| r.get(0))
            .optional()
            .map_err(|e| map_sql_err(&e))
    }

    fn verify_tenant_batch_chain(&self, tenant_id: &str) -> Result<usize, ProofError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT merkle_root, prev_batch_root FROM batches
                 WHERE tenant_id = ?1
                 ORDER BY created_at_unix ASC, rowid ASC",
            )
            .map_err(|e| map_sql_err(&e))?;
        let rows = stmt
            .query_map(params![tenant_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .map_err(|e| map_sql_err(&e))?;

        let mut expected_prev: Option<String> = None;
        let mut count = 0usize;
        for row in rows {
            let (root, prev) = row.map_err(|e| map_sql_err(&e))?;
            if prev != expected_prev {
                return Err(ProofError::InvalidMerkleProof(format!(
                    "broken batch chain at {root}: expected prev {expected_prev:?}, got {prev:?}"
                )));
            }
            expected_prev = Some(root);
            count += 1;
        }
        Ok(count)
    }

    fn insert_nda(&self, tenant_id: &str, receipt: &NdaReceipt) -> Result<(), ProofError> {
        let conn = self.lock_conn()?;
        let json = receipt.to_canonical_json()?;
        let signed = i64::try_from(receipt.signed_at_unix)
            .map_err(|_| ProofError::Provider("timestamp overflow".to_owned()))?;
        conn.execute(
            "INSERT INTO nda_receipts (receipt_id, tenant_id, artifact_sha256, receipt_json, signed_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                receipt.receipt_id,
                tenant_id,
                receipt.artifact_digest.sha256,
                json,
                signed,
            ],
        )
        .map_err(|e| map_sql_err(&e))?;
        Ok(())
    }

    fn record_webhook_event_if_new(
        &self,
        tenant_id: &str,
        event_id: &str,
        seen_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<bool, ProofError> {
        let conn = self.lock_conn()?;
        let seen = i64::try_from(seen_at_unix)
            .map_err(|_| ProofError::Provider("timestamp overflow".to_owned()))?;
        let expires = i64::try_from(expires_at_unix)
            .map_err(|_| ProofError::Provider("timestamp overflow".to_owned()))?;

        // Prune expired entries lazily, then atomically INSERT OR IGNORE.
        let _ = conn.execute(
            "DELETE FROM webhook_events WHERE expires_at_unix < ?1",
            params![seen],
        );
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO webhook_events (tenant_id, event_id, seen_at_unix, expires_at_unix)
                 VALUES (?1, ?2, ?3, ?4)",
                params![tenant_id, event_id, seen, expires],
            )
            .map_err(|e| map_sql_err(&e))?;
        Ok(inserted == 1)
    }
}

fn row_to_tenant(r: &rusqlite::Row<'_>) -> rusqlite::Result<TenantRecord> {
    let rate_limit: i64 = r.get(6)?;
    let created: i64 = r.get(7)?;
    Ok(TenantRecord {
        tenant_id: r.get(0)?,
        brand_name: r.get(1)?,
        api_key_hash: r.get(2)?,
        anchor_policy: r.get(3)?,
        webhook_url: r.get(4)?,
        webhook_secret: r.get(5)?,
        rate_limit_per_min: u32::try_from(rate_limit).unwrap_or(120),
        created_at_unix: u64::try_from(created).unwrap_or(0),
    })
}

struct RawBatchRow {
    root: String,
    tid: String,
    count: i64,
    anchor_json: Option<String>,
    created: i64,
    prev_batch_root: Option<String>,
}

fn map_sql_err(err: &rusqlite::Error) -> ProofError {
    ProofError::Provider(format!("sqlite error: {err}"))
}
