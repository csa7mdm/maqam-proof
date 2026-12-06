use std::sync::Arc;
use std::time::Duration;

use proof_core::{ProofError, ProofReceipt};
use tokio::sync::{mpsc, oneshot};

use crate::store::ProofStore;

struct WriteRequest {
    tenant_id: String,
    receipt: ProofReceipt,
    reply: oneshot::Sender<Result<(), ProofError>>,
}

/// Bounded Group-Commit write coalescer that batches concurrent `POST /v1/stamps`
/// writes into a single `SQLite` WAL `BEGIN IMMEDIATE ... COMMIT` transaction.
///
/// Decouples async HTTP concurrency from disk IOPS (essential on `$0` cloud disks
/// like GCP `e2-micro` `150 IOPS`) with zero CPU busy-spinning while preserving strict
/// crash durability: callers receive `Ok(())` ONLY after `tx.commit()` succeeds.
#[derive(Clone)]
pub struct StampWriteCoalescer {
    tx: mpsc::Sender<WriteRequest>,
}

impl std::fmt::Debug for StampWriteCoalescer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StampWriteCoalescer")
            .finish_non_exhaustive()
    }
}

impl StampWriteCoalescer {
    /// Spawns a dedicated background writer OS thread coalescing up to `max_batch`
    /// stamps per `commit_window` into one durable `SQLite` WAL transaction.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if the OS writer thread fails to spawn.
    pub fn spawn(
        store: Arc<dyn ProofStore>,
        max_batch: usize,
        commit_window: Duration,
    ) -> Result<Self, ProofError> {
        let (tx, mut rx) = mpsc::channel::<WriteRequest>(4096);
        let max_batch = max_batch.max(1);

        std::thread::Builder::new()
            .name("mproof-wal-writer".to_owned())
            .spawn(move || {
                let mut batch: Vec<WriteRequest> = Vec::with_capacity(max_batch);
                while let Some(first) = rx.blocking_recv() {
                    batch.clear();
                    batch.push(first);

                    // Non-spinning drain of already-queued items
                    while batch.len() < max_batch {
                        match rx.try_recv() {
                            Ok(req) => batch.push(req),
                            Err(_) => break,
                        }
                    }

                    // If under max_batch and a coalescing window is configured, sleep once
                    // (0% CPU spin on 1-2 vCPU hosts) then drain any newly arrived peers.
                    if batch.len() < max_batch && !commit_window.is_zero() {
                        std::thread::sleep(commit_window);
                        while batch.len() < max_batch {
                            match rx.try_recv() {
                                Ok(req) => batch.push(req),
                                Err(_) => break,
                            }
                        }
                    }

                    let payload: Vec<(String, ProofReceipt)> = batch
                        .iter()
                        .map(|r| (r.tenant_id.clone(), r.receipt.clone()))
                        .collect();

                    match store.insert_stamps_batch(&payload) {
                        Ok(outcomes) => {
                            for (req, outcome) in batch.drain(..).zip(outcomes) {
                                let _ = req.reply.send(outcome);
                            }
                        }
                        Err(err) => {
                            for req in batch.drain(..) {
                                let _ = req.reply.send(Err(err.clone()));
                            }
                        }
                    }
                }
            })
            .map_err(|e| ProofError::Provider(format!("failed to spawn WAL writer thread: {e}")))?;

        Ok(Self { tx })
    }

    /// Enqueues a stamp for durable Group-Commit insertion and awaits the commit result.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if the writer channel closed or commit failed.
    pub async fn submit(&self, tenant_id: String, receipt: ProofReceipt) -> Result<(), ProofError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteRequest {
                tenant_id,
                receipt,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ProofError::Provider("write coalescer channel closed".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| ProofError::Provider("write coalescer dropped reply".to_owned()))?
    }
}
