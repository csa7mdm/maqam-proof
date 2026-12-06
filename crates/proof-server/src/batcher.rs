use proof_core::{AnchorProvider, MerkleTree, ProofError, ProofReceipt, ReceiptDraft, Signer};
use serde::Serialize;

use crate::store::{ProofStore, StoredBatch};
use crate::webhook::{sign_webhook_payload, WebhookDelivery};

/// Outcome of a single Merkle batch flush across all tenants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchFlushSummary {
    /// Batches committed during this flush.
    pub batches: Vec<StoredBatch>,
    /// Signed outbound webhook deliveries for tenants with a configured webhook secret.
    pub webhook_deliveries: Vec<WebhookDelivery>,
}

#[derive(Serialize)]
struct BatchWebhookPayload<'a> {
    event: &'static str,
    tenant_id: &'a str,
    merkle_root: &'a str,
    prev_batch_root: Option<&'a str>,
    leaf_count: usize,
    anchored_at_unix: u64,
}

/// Flushes all pending (unbatched) stamps per tenant into deterministic RFC 6962
/// Merkle batches, anchors each root via `anchor_provider`, re-signs updated LTV
/// receipts with their inclusion proofs, commits atomically, and emits signed
/// [`WebhookDelivery`] payloads for tenants with configured webhooks.
///
/// # Errors
/// Returns [`ProofError`] if storage, Merkle construction, anchoring, signing, or
/// webhook HMAC signing fails.
pub fn flush_pending_batches(
    store: &dyn ProofStore,
    signer: &dyn Signer,
    anchor_provider: &dyn AnchorProvider,
    now_unix: u64,
) -> Result<BatchFlushSummary, ProofError> {
    let tenants = store.list_tenants()?;
    let mut batches = Vec::new();
    let mut webhook_deliveries = Vec::new();

    for tenant in tenants {
        let pending = store.list_unbatched_stamps(&tenant.tenant_id)?;
        if pending.is_empty() {
            continue;
        }

        let mut leaf_payloads = Vec::with_capacity(pending.len());
        for stamp in &pending {
            leaf_payloads.push(stamp.receipt.digest.canonical_leaf_bytes()?);
        }

        let tree = MerkleTree::from_leaves(&leaf_payloads)?;
        let root = tree.root();
        let root_hex = tree.root_hex();
        let anchor = anchor_provider.anchor_root(&root)?;

        let mut updated_receipts = Vec::with_capacity(pending.len());
        for (idx, stamp) in pending.into_iter().enumerate() {
            let merkle_proof = tree.prove(idx)?;
            let mut anchors = stamp.receipt.anchors;
            anchors.push(anchor.clone());

            let updated = ProofReceipt::issue(
                ReceiptDraft {
                    receipt_id: stamp.receipt.receipt_id,
                    created_at_unix: stamp.receipt.created_at_unix,
                    digest: stamp.receipt.digest,
                    merkle: Some(merkle_proof),
                    anchors,
                    timestamps: stamp.receipt.timestamps,
                    provenance: stamp.receipt.provenance,
                },
                signer,
            )?;
            updated_receipts.push(updated);
        }

        let prev_batch_root = store.get_latest_batch_root(&tenant.tenant_id)?;
        let batch = StoredBatch {
            merkle_root: root_hex.clone(),
            tenant_id: tenant.tenant_id.clone(),
            leaf_count: updated_receipts.len(),
            anchor: Some(anchor),
            created_at_unix: now_unix,
            prev_batch_root: prev_batch_root.clone(),
        };
        store.commit_batch(&batch, &updated_receipts)?;

        if let (Some(url), Some(secret)) = (&tenant.webhook_url, &tenant.webhook_secret) {
            let payload = BatchWebhookPayload {
                event: "batch.anchored",
                tenant_id: &tenant.tenant_id,
                merkle_root: &root_hex,
                prev_batch_root: prev_batch_root.as_deref(),
                leaf_count: batch.leaf_count,
                anchored_at_unix: now_unix,
            };
            let raw_body = serde_json::to_vec(&payload)
                .map_err(|e| ProofError::Serialization(e.to_string()))?;
            let event_id = format!("evt_batch_{}", &root_hex[..16]);
            let signature_header = sign_webhook_payload(secret, now_unix, &event_id, &raw_body)?;
            webhook_deliveries.push(WebhookDelivery {
                tenant_id: tenant.tenant_id.clone(),
                target_url: url.clone(),
                event_id,
                timestamp_unix: now_unix,
                signature_header,
                raw_body,
            });
        }

        batches.push(batch);
    }

    Ok(BatchFlushSummary {
        batches,
        webhook_deliveries,
    })
}
