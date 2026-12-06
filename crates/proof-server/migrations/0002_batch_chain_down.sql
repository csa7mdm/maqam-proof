-- Rollback for 0002_batch_chain.sql (SQLite 3.35+)
ALTER TABLE batches DROP COLUMN prev_batch_root;
