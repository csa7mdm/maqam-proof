-- Maqam Proof (وثيقة) — Slice 4 Hardening Migration 0002
-- Adds tamper-evident append-only batch chain pointer per tenant.
ALTER TABLE batches ADD COLUMN prev_batch_root TEXT;
