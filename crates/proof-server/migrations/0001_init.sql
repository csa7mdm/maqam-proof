-- Maqam Proof (وثيقة) — Slice 2 Initial Schema (SQLite WAL)
-- Zero-PII by design: stores only tenant IDs, hashed API keys, cryptographic digests, and LTV receipts.

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id TEXT PRIMARY KEY NOT NULL,
    brand_name TEXT NOT NULL,
    api_key_hash TEXT NOT NULL UNIQUE,
    anchor_policy TEXT NOT NULL DEFAULT 'ots_only',
    webhook_url TEXT,
    webhook_secret TEXT,
    rate_limit_per_min INTEGER NOT NULL DEFAULT 120,
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS batches (
    tenant_id TEXT NOT NULL,
    merkle_root TEXT NOT NULL,
    leaf_count INTEGER NOT NULL,
    anchor_json TEXT,
    created_at_unix INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, merkle_root),
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_batches_tenant ON batches(tenant_id, created_at_unix DESC);

CREATE TABLE IF NOT EXISTS stamps (
    tenant_id TEXT NOT NULL,
    receipt_id TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    blake3_hex TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    batch_root TEXT,
    created_at_unix INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, receipt_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, batch_root) REFERENCES batches(tenant_id, merkle_root) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_stamps_tenant_unbatched ON stamps(tenant_id, batch_root, created_at_unix ASC);

CREATE TABLE IF NOT EXISTS nda_receipts (
    tenant_id TEXT NOT NULL,
    receipt_id TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    signed_at_unix INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, receipt_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_nda_tenant ON nda_receipts(tenant_id, signed_at_unix DESC);

CREATE TABLE IF NOT EXISTS webhook_events (
    tenant_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    seen_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_webhook_events_expires ON webhook_events(expires_at_unix);
